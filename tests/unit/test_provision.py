# SPDX-License-Identifier: Apache-2.0

import dataclasses
import json
import os
import stat
import subprocess
import sys
import time
from ipaddress import IPv4Address, ip_address
from pathlib import Path

import pytest

from eval_sandbox import config, constants, provision, render, sshguard, system
from eval_sandbox.config import REMOVED_PACKAGES, Facts
from tests.unit.conftest import FakeRunner

G = 1024**3
BOOT = 1_700_000_000  # when the services of the fake VM were started
FACTS = Facts((IPv4Address("1.1.1.1"),), 42, 992, (), (22,), (), "ubuntu", True, 100 * G)
SYSCTLS = {
    "net.ipv4.ip_forward": "0",
    "kernel.io_uring_disabled": "2",
    "kernel.unprivileged_userns_clone": "0",
    "kernel.core_pattern": "core",
    "kernel.yama.ptrace_scope": "2",
    "net.core.rmem_max": "4194304",
    "net.ipv4.tcp_tw_reuse": "1",
}


def make_config(admin="", agent="", logging='volume_size = "2G"') -> config.Config:
    return config.parse(
        f"""
        version = 1
        [admin]
        ssh_from = ["192.168.1.0/24"]
        {admin}
        [agent]
        disk = "4G"
        {agent}
        [[llm]]
        name = "coder"
        url = "http://192.168.1.50:8000"
        models = ["m"]
        [logging]
        stop_run_free = "256M"
        {logging}
        """
    )


class Interrupted(Exception):
    pass


class FakeVM(FakeRunner):
    """An Ubuntu VM whose commands change the files below `root` and the state below."""

    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root
        self.changes: list[list[str]] = []  # commands that can change something
        self.stop_before: int | None = None  # number of the changing command that is not reached
        self.stop_after: int | None = None  # number of the changing command after which nothing more happens
        self.mounted: set[str] = set()
        self.filesystems: dict[str, int] = {}  # image: size of the file system
        self.holes: set[str] = set()  # images of which not every block is allocated
        self.broken: set[str] = set()  # commands without any effect
        running = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active"}
        names = [*provision.BACKGROUND_UNITS, provision.TIMESYNCD, provision.JOURNALD, provision.JOURNAL_AUDIT_SOCKET]
        names += ["auditd.service", "systemd-resolved.service"]
        self.units = {name: running | {"ActiveEnterTimestamp": f"@{BOOT}"} for name in names}
        del self.units["ua-timer.timer"]
        self.packages = {*constants.BASE_PACKAGES, *REMOVED_PACKAGES, "openssh-server", "ubuntu-server", "sudo"}
        self.needs = {"ubuntu-server": "apport"}
        self.virtual = {"mail-transport-agent"}
        for path, text in {
            "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n"
            "systemd-resolve:x:992:992::/:/usr/sbin/nologin\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n",
            "etc/group": "root:x:0:\nsudo:x:27:ubuntu\nubuntu:x:1000:\n",
            "etc/shadow": "root:*:1::::::\nubuntu:$6$x:1::::::\n",
            "etc/subuid": "ubuntu:100000:65536\n",
            "etc/subgid": "ubuntu:100000:65536\n",
            "etc/ssl/certs/ca-certificates.crt": "OTHER CERTIFICATE\n",
            "proc/sys/net/ipv4/ip_forward": "1\n",
            "proc/sys/kernel/io_uring_disabled": "0\n",
            "proc/sys/kernel/core_pattern": "|/usr/share/apport/apport\n",
            "proc/sys/kernel/yama/ptrace_scope": "1\n",
            "proc/sys/net/core/rmem_max": "212992\n",
            "proc/sys/net/ipv4/tcp_tw_reuse": "2\n",
            "proc/sys/kernel/unprivileged_userns_clone": "1\n",
        }.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        for path in ("sysctl.d", "tmpfiles.d", "audit", "apt/apt.conf.d", "systemd/system"):
            (root / "etc" / path).mkdir(parents=True)
        for path in ("home", "usr/local/share/ca-certificates", "var/lib/systemd/linger"):
            (root / path).mkdir(parents=True)

    def _answer(self, argv: list[str]) -> tuple[str, int]:
        if self._reads(argv):
            return self._execute(argv)
        if len(self.changes) == self.stop_before:
            raise Interrupted
        self.changes.append(argv)
        answer = ("", 0) if argv[0] in self.broken else self._execute(argv)
        if len(self.changes) == self.stop_after:
            raise Interrupted
        return answer

    def _reads(self, argv: list[str]) -> bool:
        if argv[0] == "fallocate":  # on an image that already has this size it does nothing
            return os.path.exists(argv[3]) and os.stat(argv[3]).st_size == int(argv[2])
        if argv[0] == "apt-get":
            return "-s" in argv
        reading = ["dpkg-query"], ["dumpe2fs"], ["systemctl", "show"], ["losetup", "-n"]
        reading += ["ssh-keygen", "-l"], ["/usr/sbin/sshd", "-T"], ["ip"], ["ss"]
        return any(argv[: len(prefix)] == prefix for prefix in reading)

    def _execute(self, argv: list[str]) -> tuple[str, int]:
        name = argv[0].rpartition("/")[2].replace("-", "_").replace(".", "_")
        handler = getattr(self, f"do_{name}", None)
        return super()._answer(argv) if handler is None else (handler(argv) or ("", 0))

    # users

    def _edit(self, path: str, change) -> None:
        file = self.root / path
        lines = [change(line.split(":")) for line in file.read_text().splitlines()]
        file.write_text("".join(":".join(fields) + "\n" for fields in lines if fields))

    def _append(self, path: str, line: str) -> None:
        with (self.root / path).open("a") as f:
            f.write(line + "\n")

    def do_groupadd(self, argv):
        assert argv[1] == "-g"
        self._append("etc/group", f"{argv[3]}:x:{argv[2]}:")

    def do_useradd(self, argv):
        options = dict(zip(argv[2:9:2], argv[3:10:2], strict=False))
        assert argv[1] == "-r" and argv[6] == "-M", argv
        uid, gid, home, shell, name = argv[3], argv[5], argv[8], argv[10], argv[11]
        assert options["-u"] == uid and f":{gid}:" in (self.root / "etc/group").read_text()
        self._append("etc/passwd", f"{name}:x:{uid}:{gid}::{home}:{shell}")
        self._append("etc/shadow", f"{name}:!:1::::::")

    def do_usermod(self, argv):
        user = argv[-1]
        if argv[1] == "-L":
            self._edit("etc/shadow", lambda f: [f[0], "!" + f[1], *f[2:]] if f[0] == user else f)
        elif argv[1] == "-G":
            assert argv[2] == ""
            self._edit("etc/group", lambda f: [*f[:3], ",".join(m for m in f[3].split(",") if m != user)])
        elif argv[1] == "-d":
            assert argv[3] == "-s"
            self._edit("etc/passwd", lambda f: [*f[:5], argv[2], argv[4]] if f[0] == user else f)
        else:
            path = {"--del-subuids": "etc/subuid", "--del-subgids": "etc/subgid"}[argv[1]]
            first, last = map(int, argv[2].split("-"))
            gone = [str(first), str(last - first + 1)]
            self._edit(path, lambda f: None if f == [user, *gone] else f)

    # systemd

    def _unit(self, name: str) -> dict[str, str]:
        if name.startswith("user@") or (self.root / "etc/systemd/system" / name).exists():
            return self.units.setdefault(name, {"LoadState": "loaded", "UnitFileState": "", "ActiveState": "inactive"})
        return self.units.get(name, {"LoadState": "not-found", "UnitFileState": "", "ActiveState": "inactive"})

    def do_systemctl(self, argv):
        if argv[1:] == ["daemon-reload"]:
            return None
        verb, *options, name = argv[1:]
        unit, now = self._unit(name), f"@{int(time.time())}"
        if verb == "show":
            assert options[0] == "--timestamp=unix"
            return "".join(f"{p}={unit.get(p, '')}\n" for p in options[2].split(",")), 0
        if unit["LoadState"] == "not-found":
            return f"Unit {name} not found.", 5
        if verb == "mask":
            unit["LoadState"] = unit["UnitFileState"] = "masked"
        elif verb == "enable":
            unit["UnitFileState"] = "enabled"
            if "--now" in options:
                assert name.endswith(".mount")
                self._mount(name)
        elif verb in ("disable", "stop"):
            if verb == "disable":
                unit["UnitFileState"] = "disabled"
            if verb == "stop" or "--now" in options:
                unit |= {"ActiveState": "inactive", "InactiveEnterTimestamp": now}
        elif verb == "restart":
            unit |= {"ActiveState": "active", "ActiveEnterTimestamp": now}
        else:
            pytest.fail(f"unexpected command: {argv}")

    def _mount(self, unit: str) -> None:
        text = (self.root / "etc/systemd/system" / unit).read_text()
        settings = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and line[0] != "#")
        image, where = f"{self.root}{settings['What']}", settings["Where"]
        if image not in self.filesystems:
            return  # not a file system
        Path(where).mkdir(parents=True, exist_ok=True)
        assert os.listdir(where) == [], "created before the volume was mounted"
        self.mounted.add(where)

    # volumes

    def do_fallocate(self, argv):
        size, path = int(argv[2]), argv[3]
        with open(path, "ab"):
            os.truncate(path, max(size, os.stat(path).st_size))
        self.holes.discard(path)

    def do_mkfs_ext4(self, argv):
        assert argv[1:5] == ["-q", "-F", "-m", "0"]
        # The file is renamed afterwards.
        self.filesystems[argv[5].removesuffix(".new")] = os.stat(argv[5]).st_size

    def do_losetup(self, argv):
        if argv[1] == "-n":
            assert argv[2:5] == ["-O", "NAME", "-j"]
            return f"/dev/loop:{argv[5]}\n", 0

    def do_dumpe2fs(self, argv):
        size = self.filesystems[argv[2].removeprefix("/dev/loop:")]
        text = f"Filesystem state:         clean\nBlock count:              {size // 4096}\n"
        return text + "Block size:               4096\n", 0

    def do_resize2fs(self, argv):
        assert self.changes[-2] == ["losetup", "-c", argv[1]]
        image = argv[1].removeprefix("/dev/loop:")
        self.filesystems[image] = os.stat(image).st_size
        self.holes.add(image)  # as on the VM: clearing the new inode tables punches holes

    # CA, kernel

    def do_python(self, argv):
        assert argv[1:3] == ["-I", "-c"]
        for name in ("ca.pem", "ca.p12", "ca-cert.pem", "ca-cert.p12", "ca-cert.cer", "dhparam.pem"):
            Path(argv[4], f"mitmproxy-{name}").write_text(f"THE CA {name}\n")

    def do_update_ca_certificates(self, argv):
        source = Path(provision.CA_SOURCE)
        Path(constants.CA_BUNDLE).write_text("OTHER CERTIFICATE\n" + source.read_text())
        installed = Path(provision.CA_INSTALLED)
        if not installed.is_symlink():
            installed.symlink_to(source)

    def do_sysctl(self, argv):
        for line in Path(argv[2]).read_text().splitlines():
            if " = " in line:
                name, _, value = line.partition(" = ")
                (self.root / "proc/sys" / name.replace(".", "/")).write_text(value + "\n")

    def do_systemd_tmpfiles(self, argv):
        Path(constants.RUNTIME).mkdir(exist_ok=True)

    # packages

    def do_dpkg_query(self, argv):
        return "".join(f"{name}\t1.0\tinstalled\n" for name in sorted(self.packages)), 0

    def do_dpkg(self, argv):
        assert argv[-2:] == ["--configure", "-a"]

    def do_apt_get(self, argv):
        words = [w for w in argv[1:] if not w.startswith("-") and "::" not in w]
        verb, names = words[0], words[1:]
        assert "autoremove" not in argv
        if verb == "purge":
            gone = {*names, *(p for p in self.packages if self.needs.get(p) in names)}
            if "-s" in argv:
                return "".join(f"Purg {name} [1.0]\n" for name in sorted(gone)), 0
            self.packages -= gone
            if "apport" in gone and self._unit("apport.service")["ActiveState"] == "active":
                self.units["apport.service"]["ActiveState"] = "failed"  # as on Ubuntu 24.04
        elif verb == "install":
            self.packages |= {n for n in names if not n.endswith("-")} - self.virtual


def make_vm(root: Path, monkeypatch: pytest.MonkeyPatch) -> FakeVM:
    for module in (provision, sshguard):
        for name, value in vars(module).copy().items():
            if name.isupper() and isinstance(value, str) and value.startswith("/") and not value.startswith(str(root)):
                monkeypatch.setattr(module, name, f"{root}{value}")
    vm = FakeVM(root)
    monkeypatch.setattr(system, "run", vm)
    monkeypatch.setattr(os.path, "ismount", lambda path: path in vm.mounted)
    monkeypatch.setattr(os, "sync", lambda: None)  # these two only cost time here
    monkeypatch.setattr(os, "fsync", lambda fd: None)
    monkeypatch.setattr(provision, "_ROOT", (os.getuid(), os.getgid()))
    render_all = render.render_all

    def below_root(cfg, facts):
        files = render_all(cfg, facts)
        return tuple(dataclasses.replace(f, path=f"{root}{f.path.removeprefix(str(root))}") for f in files)

    monkeypatch.setattr(render, "render_all", below_root)
    return vm


@pytest.fixture
def vm(root: Path, monkeypatch: pytest.MonkeyPatch) -> FakeVM:
    return make_vm(root, monkeypatch)


def everything(cfg: config.Config) -> list[str]:
    """In the order of `apply`."""
    changes = provision.ensure_users() + provision.ensure_directories()
    changes += provision.ensure_volumes(cfg, FACTS) + provision.ensure_ca()
    return changes + provision.harden(cfg, FACTS)


def fields(vm: FakeVM, path: str, name: str) -> list[str]:
    return next(line.split(":") for line in (vm.root / path).read_text().splitlines() if line.startswith(f"{name}:"))


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


# --- all functions together -------------------------------------------------------------------------------------------


def snapshot(vm: FakeVM) -> dict:
    files = {}
    for directory, directories, names in os.walk(vm.root):
        for name in directories + names:
            path = Path(directory, name)
            content = (
                path.read_bytes() if path.is_file() and path.suffix != ".img" else path.stat().st_size * path.is_file()
            )
            files[str(path.relative_to(vm.root))] = (mode(path), content)
    units = {n: {k: v for k, v in u.items() if "Timestamp" not in k} for n, u in vm.units.items()}
    return {"files": files, "units": units, "mounted": vm.mounted, "packages": vm.packages, "fs": vm.filesystems}


def test_second_call_changes_nothing(vm):
    cfg = make_config(admin='ntp_server = "192.168.1.1"')
    assert everything(cfg)
    before = snapshot(vm)
    vm.changes.clear()
    assert everything(cfg) == []
    assert vm.changes == []
    assert snapshot(vm) == before


@pytest.mark.parametrize("moment", ["stop_before", "stop_after"])
def test_interrupted_anywhere_the_next_call_completes_it(root, monkeypatch, moment):
    cfg = make_config()

    def fresh() -> FakeVM:
        subprocess.run(["rm", "-rf", str(root)], check=True)
        for directory in ("etc", "opt", "proc", "run", "var/lib", "var/log", "usr/local/sbin"):
            (root / directory).mkdir(parents=True)
        return make_vm(root, monkeypatch)

    vm = fresh()
    everything(cfg)
    expected, total = snapshot(vm), len(vm.changes)
    assert total > 40
    for number in range(total):
        vm = fresh()
        setattr(vm, moment, number if moment == "stop_before" else number + 1)
        with pytest.raises(Interrupted):
            everything(cfg)
        vm.stop_before = vm.stop_after = None
        last = vm.changes[-1:]
        everything(cfg)
        assert snapshot(vm) == expected, f"interrupted {moment[5:]} {last}"
        # Services must have been started after their settings were written, which the snapshot does not show.
        vm.changes.clear()
        assert everything(cfg) == [], f"interrupted {moment[5:]} {last}"


# --- facts ------------------------------------------------------------------------------------------------------------


@pytest.fixture
def facts_vm(vm, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "ubuntu")
    vm.answers = [
        (["ssh-keygen"], "256 SHA256:x ubuntu@pc (ED25519)\n", 0),
        (["ip", "-j", "address", "show"], IP_JSON, 0),
        (["ss"], SS, 0),
    ]
    vm.do_sshd = lambda argv: (
        ("port 22\nport 2222\naddressfamily any\n", 0) if Path(sshguard.SSHD_RUN_DIR).is_dir() else ("", 255)
    )
    resolv = Path(provision.RESOLV_CONF)
    resolv.parent.mkdir(parents=True)
    resolv.write_text(
        "# x\nnameserver 127.0.0.1\nnameserver 9.9.9.9\nnameserver fe80::1\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n"
    )
    return vm


IP_JSON = json.dumps(
    [
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
        {
            "ifname": "eth0",
            "addr_info": [{"family": "inet", "local": "192.168.1.9"}, {"family": "inet6", "local": "fe80::9"}],
        },
        {"ifname": "down", "addr_info": []},
    ]
)
SS = """\
0      0            192.168.1.9:22        192.168.1.5:50514
0      0      [::ffff:192.168.1.9]:22 [::ffff:192.168.1.6]:50515
"""


def test_facts_of_a_clean_vm(facts_vm):
    facts = provision.gather_facts(make_config())
    assert facts.resolvers == (IPv4Address("9.9.9.9"), IPv4Address("1.1.1.1"))
    assert (facts.apt_uid, facts.resolve_uid) == (42, 992)
    assert facts.own_addresses == tuple(map(ip_address, ("127.0.0.1", "192.168.1.9", "fe80::9")))
    assert facts.ssh_ports == (22, 2222)
    assert facts.ssh_clients == (("192.168.1.5", 50514), ("192.168.1.6", 50515))
    assert (facts.admin_user, facts.admin_has_key) == ("ubuntu", True)
    assert ["ssh-keygen", "-l", "-f", "/home/ubuntu/.ssh/authorized_keys"] in facts_vm.calls
    assert facts.free_bytes > 0


def test_no_key_means_no_key(facts_vm, monkeypatch):
    monkeypatch.delenv("SUDO_USER")
    facts_vm.answers.append((["ssh-keygen"], "x is not a public key file.\n", 255))
    facts = provision.gather_facts(make_config())
    assert (facts.admin_user, facts.admin_has_key) == ("root", False)


def test_saved_facts_win_over_detection_and_the_config_wins_over_both(facts_vm, monkeypatch):
    provision.ensure_directories()
    saved = dataclasses.replace(FACTS, detected_resolvers=(IPv4Address("8.8.8.8"),), admin_user="ubuntu")
    assert provision.save_facts(saved) is True
    assert provision.save_facts(saved) is False
    monkeypatch.setenv("SUDO_USER", "root")
    facts = provision.gather_facts(make_config())
    assert (facts.resolvers, facts.admin_user) == ((IPv4Address("8.8.8.8"),), "ubuntu")
    facts = provision.gather_facts(make_config(admin='resolver = "10.0.0.53"'))
    assert facts.resolvers == (IPv4Address("10.0.0.53"),)


def test_without_the_setting_the_resolvers_of_the_vm_come_back(facts_vm):
    """What was configured is not what the VM uses by itself, so it must not be remembered as that."""
    provision.ensure_directories()
    own = (IPv4Address("9.9.9.9"), IPv4Address("1.1.1.1"))
    for setting, expected in (
        ('resolver = "10.0.0.53"', (IPv4Address("10.0.0.53"),)),
        ("", own),
        ('resolver = "10.0.0.54"', (IPv4Address("10.0.0.54"),)),
        ("", own),
    ):
        facts = provision.gather_facts(make_config(admin=setting))
        assert facts.resolvers == expected
        provision.save_facts(facts)
        # `apply` has made systemd-resolved use them.
        Path(provision.RESOLV_CONF).write_text("".join(f"nameserver {address}\n" for address in expected))


def test_a_removed_admin_account_is_not_used(facts_vm):
    provision.ensure_directories()
    provision.save_facts(dataclasses.replace(FACTS, admin_user="gone"))
    assert provision.gather_facts(make_config()).admin_user == "ubuntu"


def test_unknown_resolver_is_left_to_check_host(facts_vm):
    Path(provision.RESOLV_CONF).unlink()
    assert provision.gather_facts(make_config()).resolvers == ()


# --- users ------------------------------------------------------------------------------------------------------------


def test_users_of_a_clean_vm(vm):
    provision.ensure_users()
    for name, uid in constants.UIDS.items():
        entry = fields(vm, "etc/passwd", name)
        assert entry[2:4] == [str(uid), str(uid)]
        assert fields(vm, "etc/group", name)[2] == str(uid)
        assert fields(vm, "etc/shadow", name)[1].startswith("!")
        login = [provision.AGENT_HOME, "/bin/bash"] if name == "agent" else ["/nonexistent", "/usr/sbin/nologin"]
        assert entry[5:] == login
    for path in (provision.CRON_DENY, provision.AT_DENY):
        assert Path(path).read_text().split() == ["agent", "eval-build"]
        assert mode(path) == 0o644
    # Lingering would start programs outside our units, and any user may turn it on for itself.
    assert vm.units["user@6100.service"]["LoadState"] == vm.units["user@6105.service"]["LoadState"] == "masked"


@pytest.mark.parametrize(
    ("path", "line", "message"),
    [
        ("etc/passwd", "bob:x:6100:1000::/:/bin/sh", 'uid 6100 belongs to "bob"'),
        ("etc/passwd", "agent:x:1001:1001::/:/bin/sh", 'user "agent" has uid 1001, not 6100'),
        ("etc/passwd", "agent:x:6100:27::/:/bin/sh", 'user "agent" has gid 27, not 6100'),
        ("etc/passwd", "bob:x:1001:6103::/:/bin/sh", 'gid 6103 belongs to "bob"'),
        ("etc/group", "staff:x:6101:", 'gid 6101 belongs to "staff"'),
        ("etc/group", "es-dns:x:999:", 'group "es-dns" has gid 999, not 6104'),
    ],
)
def test_foreign_ids_are_refused_before_any_change(vm, path, line, message):
    vm._append(path, line)
    with pytest.raises(system.SandboxError, match="needs a clean Ubuntu 24.04 VM") as e:
        provision.ensure_users()
    assert str(e.value).startswith(message)
    assert vm.changes == []


def test_everything_that_would_let_the_agent_log_in_or_gain_rights_is_undone(vm):
    provision.ensure_users()
    vm._edit("etc/shadow", lambda f: [f[0], "$6$hash", *f[2:]] if f[0] == "agent" else f)
    vm._edit("etc/group", lambda f: [*f[:3], f"{f[3]},agent"] if f[0] == "sudo" else f)
    vm._append("etc/subuid", "agent:200000:65536")
    vm._append("etc/subgid", "agent:300000:65536")
    vm._edit("etc/passwd", lambda f: [*f[:6], "/bin/sh"] if f[0] == "agent" else f)
    Path(provision.LINGER, "agent").touch()
    changes = provision.ensure_users()
    assert len(changes) == 6
    assert fields(vm, "etc/shadow", "agent")[1] == "!$6$hash"
    assert fields(vm, "etc/group", "sudo")[3] == "ubuntu"
    assert (vm.root / "etc/subuid").read_text() == (vm.root / "etc/subgid").read_text() == "ubuntu:100000:65536\n"
    assert fields(vm, "etc/passwd", "agent")[6] == "/bin/bash"
    assert not Path(provision.LINGER, "agent").exists()
    assert provision.ensure_users() == []


def test_a_correction_without_effect_is_an_error(vm):
    provision.ensure_users()
    vm._edit("etc/group", lambda f: [*f[:3], f"{f[3]},agent"] if f[0] == "sudo" else f)
    vm.broken = {"usermod"}
    with pytest.raises(system.SandboxError, match="no effect: removed agent from sudo"):
        provision.ensure_users()


def test_existing_deny_files_keep_their_lines_and_mode(vm):
    path = Path(provision.AT_DENY)
    path.write_text("alias\nbackup")
    path.chmod(0o640)
    provision.ensure_users()
    assert path.read_text() == "alias\nbackup\nagent\neval-build\n"
    assert mode(path) == 0o640


# --- directories and volumes ------------------------------------------------------------------------------------------


def test_directories(vm):
    Path(constants.ETC).mkdir()
    Path(constants.CONFIG_PATH).write_text("secret")
    provision.ensure_directories()
    modes = {
        constants.GENERATED: 0o755,
        constants.CA_DIR: 0o700,
        constants.HARNESS_ROOT: 0o755,
        provision.AGENT_HOME: 0o755,
        constants.STATE: 0o711,
        f"{constants.STATE}/build": 0o711,
        f"{constants.STATE}/volumes": 0o700,
        f"{constants.STATE}/harness": 0o700,
        constants.CONFIG_PATH: 0o600,
    }
    assert {path: mode(path) for path in modes} == modes
    os.chmod(constants.CA_DIR, 0o755)
    assert provision.ensure_directories() == [f"set owner and mode of {constants.CA_DIR}"]
    assert mode(constants.CA_DIR) == 0o700


def test_a_link_in_place_of_a_directory_is_refused(vm):
    Path(constants.ETC).symlink_to("/tmp")
    with pytest.raises(system.SandboxError, match="is not a directory"):
        provision.ensure_directories()


def test_homes_of_earlier_runs_are_closed_to_other_users(vm):
    provision.ensure_directories()
    provision.ensure_volumes(make_config(), FACTS)
    os.chmod(constants.AGENT_DATA, 0o711)  # as older versions made it
    assert any(constants.AGENT_DATA in change for change in provision.ensure_volumes(make_config(), FACTS))
    assert mode(constants.AGENT_DATA) == 0o700


def test_volumes_on_an_empty_vm(vm):
    """The fake mount fails if anything was created below the mount point before."""
    provision.ensure_directories()
    assert not Path(constants.LOG_ROOT).exists() and not Path(constants.AGENT_DATA).exists()
    provision.ensure_volumes(make_config(), FACTS)
    assert vm.mounted == {constants.LOG_ROOT, constants.AGENT_DATA}
    assert (mode(constants.LOG_ROOT), mode(constants.AGENT_DATA)) == (0o711, 0o700)
    assert mode(f"{constants.LOG_ROOT}/audit") == mode(f"{constants.LOG_ROOT}/system") == 0o700
    assert vm.filesystems == {
        f"{constants.STATE}/volumes/log.img": 2 * G,
        f"{constants.STATE}/volumes/agent.img": 4 * G,
    }
    # mkfs.ext4 discards the blocks of the image, so they must be allocated after it.
    image = f"{constants.STATE}/volumes/log.img"
    assert [c for c in vm.calls if image in c[-1]][-1] != ["mkfs.ext4", "-q", "-F", "-m", "0", image + ".new"]
    assert vm.calls.index(["fallocate", "-l", str(2 * G), image]) > vm.calls.index(
        ["mkfs.ext4", "-q", "-F", "-m", "0", image + ".new"]
    )


def test_unit_names_are_those_of_systemd():
    assert provision.mount_unit("/var/log/eval-sandbox") == r"var-log-eval\x2dsandbox.mount"
    assert provision.mount_unit("/var/lib/eval-sandbox/agent") == r"var-lib-eval\x2dsandbox-agent.mount"


def test_files_below_an_unmounted_mount_point_are_not_hidden(vm):
    provision.ensure_directories()
    Path(constants.LOG_ROOT).mkdir()
    Path(constants.LOG_ROOT, "old.log").touch()
    with pytest.raises(system.SandboxError, match="is not mounted but contains files: move them elsewhere"):
        provision.ensure_volumes(make_config(), FACTS)
    assert vm.mounted == set()


def test_a_damaged_image_is_reported_and_not_replaced(vm):
    provision.ensure_directories()
    image = Path(constants.STATE, "volumes/log.img")
    image.write_bytes(b"evidence")
    with pytest.raises(system.SandboxError, match="could not be mounted.*\n.*roll back the VM"):
        provision.ensure_volumes(make_config(), FACTS)
    assert image.read_bytes().startswith(b"evidence")
    assert not any(c[0] == "mkfs.ext4" for c in vm.calls)


def test_growing_a_volume(vm):
    provision.ensure_directories()
    provision.ensure_volumes(make_config(), FACTS)
    image = f"{constants.STATE}/volumes/log.img"
    vm.changes.clear()
    larger = make_config(logging='volume_size = "3G"')
    assert provision.ensure_volumes(larger, FACTS) == [f"allocated {image}", f"enlarged the file system in {image}"]
    assert vm.filesystems[image] == 3 * G
    assert [c[0] for c in vm.changes] == ["fallocate", "losetup", "resize2fs"]
    assert vm.holes == set()
    assert provision.ensure_volumes(larger, FACTS) == []


def test_growing_is_completed_after_an_interruption(vm):
    provision.ensure_directories()
    provision.ensure_volumes(make_config(), FACTS)
    larger = make_config(logging='volume_size = "3G"')
    vm.stop_after = len(vm.changes) + 1  # the image has grown, its file system has not
    with pytest.raises(Interrupted):
        provision.ensure_volumes(larger, FACTS)
    vm.stop_after = None
    provision.ensure_volumes(larger, FACTS)
    assert vm.filesystems[f"{constants.STATE}/volumes/log.img"] == 3 * G


def test_a_smaller_size_never_shrinks_an_image(vm):
    provision.ensure_directories()
    provision.ensure_volumes(make_config(logging='volume_size = "3G"'), FACTS)
    provision.ensure_volumes(make_config(), FACTS)
    assert os.stat(f"{constants.STATE}/volumes/log.img").st_size == 3 * G


# --- CA ---------------------------------------------------------------------------------------------------------------


def test_ca_from_the_real_mitmproxy(vm, monkeypatch):
    from cryptography import x509
    from mitmproxy.certs import CertStore

    provision.ensure_directories()

    def real(argv):
        done = subprocess.run([sys.executable, *argv[1:]], capture_output=True, text=True)
        return done.stdout + done.stderr, done.returncode

    monkeypatch.setattr(vm, "do_python", real, raising=False)
    assert provision.ensure_ca() == [f"created {constants.CA_DIR}", "added the CA to the trusted certificates"]
    ca = Path(constants.CA_DIR)
    # The .p12 files also hold the key.
    assert sorted(os.listdir(ca)) == ["mitmproxy-ca-cert.pem", "mitmproxy-ca.pem", "mitmproxy-dhparam.pem"]
    assert {mode(ca / name) for name in os.listdir(ca)} == {0o600}
    assert mode(ca) == 0o700
    pem = (ca / "mitmproxy-ca-cert.pem").read_bytes()
    certificate = x509.load_pem_x509_certificate(pem)
    assert certificate.subject.rfc4514_string() == "O=Internet Services,CN=Internet Services Root R1"
    trusted = Path(provision.CA_SOURCE).read_text()
    assert trusted.encode() == pem and "PRIVATE" not in trusted
    assert mode(provision.CA_SOURCE) == 0o644
    # The proxies can use it.
    CertStore.from_store(ca, "mitmproxy", 2048)


def test_an_existing_ca_is_kept(vm):
    provision.ensure_directories()
    provision.ensure_ca()
    key = Path(constants.CA_DIR, "mitmproxy-ca.pem")
    key.write_text("mine")
    assert provision.ensure_ca() == []
    assert key.read_text() == "mine"


def test_an_incomplete_ca_is_not_replaced_silently(vm):
    provision.ensure_directories()
    provision.ensure_ca()
    Path(constants.CA_DIR, "mitmproxy-dhparam.pem").unlink()
    with pytest.raises(system.SandboxError, match="is incomplete: delete it, then run"):
        provision.ensure_ca()


def test_the_bundle_decides_whether_the_ca_is_trusted(vm):
    """The installed file is a link to our copy, so it always looks right, also when the bundle has an older CA."""
    provision.ensure_directories()
    provision.ensure_ca()
    Path(constants.CA_BUNDLE).write_text("OTHER CERTIFICATE\nAN OLDER CA\n")
    assert provision.ensure_ca() == ["added the CA to the trusted certificates"]
    vm.broken = {"update-ca-certificates"}
    Path(constants.CA_BUNDLE).write_text("OTHER CERTIFICATE\n")
    with pytest.raises(system.SandboxError, match="did not add"):
        provision.ensure_ca()


# --- packages ---------------------------------------------------------------------------------------------------------


def test_missing_packages(vm):
    vm.packages -= {"bpftrace"}
    cfg = make_config(agent='packages = ["git", "nftables", "openssh-server"]')
    assert provision.missing_packages(cfg) == ["bpftrace", "git"]


def test_install_packages_never_brings_back_what_was_removed(vm):
    provision.install_packages(["git"], None)
    commands = [c for c in vm.changes if c[0] in ("dpkg", "apt-get")]
    assert commands[0][0] == "dpkg"  # first repair what an interrupted call left
    assert commands[1][-2:] == ["update", "--error-on=any"]
    assert commands[2][-9:] == ["install", "-y", "git", *(f"{name}-" for name in REMOVED_PACKAGES)][-9:]
    assert "git" in vm.packages


def test_a_virtual_package_is_an_error(vm):
    """It would look missing at every `apply`, which would open the online window each time."""
    with pytest.raises(system.SandboxError, match="did not install a package named mail-transport-agent"):
        provision.install_packages(["git", "mail-transport-agent"], None)


def test_apt_never_asks_and_is_never_killed(monkeypatch):
    seen = {}
    monkeypatch.setattr(system, "run", lambda argv, **options: seen.update(options, argv=argv))
    provision.apt(["install", "-y", "git"], None)
    assert seen["env"] == {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
    assert seen["timeout"] is None
    assert seen["argv"] == [
        "apt-get",
        *("-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"),
        *("-o", "DPkg::Lock::Timeout=600", "-o", "Acquire::ForceIPv4=true"),
        *("install", "-y", "git"),
    ]


def test_upgrade_system(vm):
    provision.upgrade_system(None)
    assert [c[9:] for c in vm.changes if c[0] == "apt-get"] == [
        ["update", "--error-on=any"],
        ["full-upgrade", "-y"],
        ["clean"],
    ]


# --- hardening --------------------------------------------------------------------------------------------------------


@pytest.fixture
def ready(vm):
    """A VM on which everything before `harden` is done."""
    provision.ensure_users()
    provision.ensure_directories()
    provision.ensure_volumes(make_config(), FACTS)
    vm.changes.clear()
    return vm


def test_harden_a_clean_vm(ready):
    provision.harden(make_config(), FACTS)
    assert not ready.packages & {*REMOVED_PACKAGES, "ubuntu-server"}
    assert "openssh-server" in ready.packages
    for name in (*provision.BACKGROUND_UNITS, provision.TIMESYNCD):
        if name in ready.units:
            assert ready.units[name]["UnitFileState"] == "disabled", name
            assert ready.units[name]["ActiveState"] == "inactive", name
    assert "ua-timer.timer" not in str(ready.changes)  # does not exist here
    for name, value in SYSCTLS.items():
        assert (ready.root / "proc/sys" / name.replace(".", "/")).read_text().strip() == value
    assert mode(ready.root / "etc/audit/auditd.conf") == 0o640
    assert (ready.root / "etc/apt/apt.conf.d/99eval-sandbox").exists()
    assert os.listdir(constants.GENERATED) == []  # left to `apply`, like the firewall and our own units


def test_journald_lets_go_of_the_audit_socket(ready):
    provision.harden(make_config(), FACTS)
    assert ready.units[provision.JOURNAL_AUDIT_SOCKET]["LoadState"] == "masked"
    # If journald restarted while the socket was still active, systemd would hand it over again.
    order = [c[1:] for c in ready.changes if c[-1] in (provision.JOURNAL_AUDIT_SOCKET, provision.JOURNALD)]
    assert order == [
        ["mask", provision.JOURNAL_AUDIT_SOCKET],
        ["stop", provision.JOURNAL_AUDIT_SOCKET],
        ["restart", provision.JOURNALD],
    ]


def test_purge_leaves_no_failed_unit(ready):
    ready.packages.add("apport")
    ready.units["apport.service"] = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active"}
    provision.harden(make_config(), FACTS)
    assert "apport" not in ready.packages
    assert ready.units["apport.service"]["ActiveState"] == "inactive"


@pytest.mark.parametrize("vital", ["openssh-server", "nftables", "linux-image-generic", "systemd-resolved"])
def test_purge_is_refused_if_it_would_take_the_vm_down(ready, vital):
    ready.packages.add(vital)
    ready.needs[vital] = "snapd"
    before = set(ready.packages)
    with pytest.raises(system.SandboxError, match=f"would also remove {vital}, which this VM needs"):
        provision.harden(make_config(), FACTS)
    assert ready.packages == before


def test_purge_is_refused_if_it_would_remove_a_configured_package(ready):
    ready.packages.add("software-properties-common")
    ready.needs["software-properties-common"] = "packagekit"
    cfg = make_config(agent='packages = ["software-properties-common"]')
    with pytest.raises(system.SandboxError, match='agent.packages: "software-properties-common" needs a package'):
        provision.harden(cfg, FACTS)
    assert "software-properties-common" in ready.packages


def test_ntp_server(ready):
    """timesyncd must not run before its settings are written: it would ask Ubuntu's servers."""
    ready.units[provision.TIMESYNCD] |= {"UnitFileState": "disabled", "ActiveState": "inactive"}
    provision.harden(make_config(admin='ntp_server = "192.168.1.1"'), FACTS)
    assert ready.units[provision.TIMESYNCD]["UnitFileState"] == "enabled"
    assert ready.units[provision.TIMESYNCD]["ActiveState"] == "active"
    commands = [c for c in ready.changes if c[-1] == provision.TIMESYNCD]
    assert commands == [["systemctl", "enable", provision.TIMESYNCD], ["systemctl", "restart", provision.TIMESYNCD]]


@pytest.mark.parametrize("unit", ["auditd.service", "systemd-resolved.service"])
@pytest.mark.parametrize("state", [{"ActiveEnterTimestamp": f"@{BOOT}"}, {"ActiveState": "failed"}])
def test_a_service_that_does_not_run_with_its_settings_is_restarted(ready, unit, state):
    """For example because `apply` died between writing the file and the restart."""
    provision.harden(make_config(), FACTS)
    ready.changes.clear()
    ready.units[unit] |= state
    assert provision.harden(make_config(), FACTS) == [f"restarted {unit}"]
    assert ready.changes == [["systemctl", "daemon-reload"], ["systemctl", "restart", unit]]


def test_a_changed_kernel_setting_is_set_again(ready):
    provision.harden(make_config(), FACTS)
    path = ready.root / "proc/sys/net/ipv4/ip_forward"
    path.write_text("1\n")
    assert provision.harden(make_config(), FACTS) == ["loaded the kernel settings"]
    assert path.read_text() == "0\n"


def test_a_kernel_setting_that_cannot_be_set_is_an_error(ready):
    ready.broken = {"sysctl"}
    with pytest.raises(system.SandboxError, match="kernel setting net.ipv4.ip_forward could not be set: it is 1"):
        provision.harden(make_config(), FACTS)
    (ready.root / "proc/sys/net/ipv4/ip_forward").unlink()
    with pytest.raises(system.SandboxError, match="could not be set: it does not exist"):
        provision.harden(make_config(), FACTS)


def test_new_directories_are_readable_by_services_whatever_the_umask_is(ready):
    old = os.umask(0o077)
    try:
        provision.harden(make_config(), FACTS)
    finally:
        os.umask(old)
    assert mode(ready.root / "etc/systemd/resolved.conf.d") == 0o755


def test_write_generated_gives_the_file_to_its_service(vm, owners):
    path = vm.root / "etc/gateway.json"
    file = render.GeneratedFile(str(path), "{}", mode=0o640, group="es-llm")
    assert provision.write_generated([file]) == [f"wrote {path}"]
    assert owners[path] == (0, 6101)
    assert provision.write_generated([file]) == []
