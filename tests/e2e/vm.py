# SPDX-License-Identifier: Apache-2.0
"""The test VM as seen from the development machine: SSH, copying, rollback through Proxmox, and recording a run.

Everything about the owner's network comes from the environment and is never written anywhere:

    EVAL_VM                user@host. The account needs sudo without a password, and must be a member of `sudo`
    EVAL_PVE_URL           https://host:8006                these are needed only for rollback and reset
    EVAL_PVE_NODE          name of the Proxmox node
    EVAL_PVE_VMID          number of the VM
    EVAL_PVE_TOKEN         USER@REALM!NAME=SECRET
    EVAL_PVE_FINGERPRINT   SHA-256 of the server's certificate, with or without colons
    EVAL_PVE_SNAPSHOT      default: eval-clean-8g
    EVAL_SSH_FROM          the network that may log in, for example 192.0.2.0/24; default: only the address we have now
    EVAL_SITES             the command that manages containers on the Proxmox host, for test_sites.py. It is called with
                           the words that tests/proxmox/eval-site describes, for example an ssh command with its key.
                           Without it these tests are left out. proxmox/README.md, section 1, describes the bridge
"""

import hashlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = "/opt/eval-e2e"  # everything of ours on the VM; only root can read it
STUBNET = f"bash {WORK}/src/tests/e2e/stubnet.sh"
LOGS = "/var/log/eval-sandbox"
AGENT_DATA = "/var/lib/eval-sandbox/agent"
RUN_ID = re.compile(r"[0-9]{8}t[0-9]{6}z-[0-9a-f]{4}")

HEARTBEAT = 0.2  # seconds between packets of our own SSH connection, which the canary must see

type Runner = Callable[..., subprocess.CompletedProcess[bytes]]


class VmError(Exception):
    """Something about the VM, not about what is being tested."""


class CommandFailed(VmError):
    def __init__(self, command: str, result: subprocess.CompletedProcess[bytes]):
        self.result = result
        output = (result.stdout + result.stderr).decode(errors="replace").strip()
        super().__init__(f"exit {result.returncode}: {command[:300]}\n{output[-4000:]}")


# --- Proxmox ----------------------------------------------------------------------------------------------------------


class _PinnedConnection(http.client.HTTPSConnection):
    """Checks the certificate in `connect`, so that no byte of a request can reach another server."""

    def __init__(self, host: str, port: int, fingerprint: str, timeout: float):
        # The fingerprint takes the place of the usual checks: Proxmox makes its own certificate.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, timeout=timeout, context=context)
        self._fingerprint = fingerprint

    def connect(self) -> None:
        super().connect()
        found = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
        if found != self._fingerprint:
            self.close()
            raise VmError(f"the Proxmox server has another certificate than EVAL_PVE_FINGERPRINT says: {found}")


class Pve:
    """One VM in the Proxmox API."""

    def __init__(
        self,
        url: str,
        node: str,
        vmid: str,
        token: str,
        fingerprint: str,
        snapshot: str = "eval-clean-8g",
        *,
        sleep: Callable[[float], None] = time.sleep,
    ):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
            raise VmError("EVAL_PVE_URL must look like https://host:8006")
        # Checked here, because http.client would show a token with a stray newline in its error message.
        if not re.fullmatch(r"[^\s@!=]+@[^\s@!=]+![^\s@!=]+=[0-9A-Za-z-]+", token):
            raise VmError("EVAL_PVE_TOKEN must look like USER@REALM!NAME=SECRET")
        pin = fingerprint.replace(":", "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise VmError("EVAL_PVE_FINGERPRINT must be a SHA-256 fingerprint: 64 hexadecimal digits")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", node) or not re.fullmatch(r"[0-9]+", vmid):
            raise VmError("EVAL_PVE_NODE must be a host name and EVAL_PVE_VMID a number")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", snapshot):
            raise VmError("EVAL_PVE_SNAPSHOT is not a snapshot name")
        self._host, self._port, self._pin, self._token = parts.hostname, parts.port or 8006, pin, token
        self._node, self._vm, self.snapshot, self._sleep = node, f"/nodes/{node}/qemu/{vmid}", snapshot, sleep

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Pve":
        names = ["EVAL_PVE_URL", "EVAL_PVE_NODE", "EVAL_PVE_VMID", "EVAL_PVE_TOKEN", "EVAL_PVE_FINGERPRINT"]
        if missing := [name for name in names if not env.get(name)]:
            raise VmError(f"not set in the environment: {', '.join(missing)}")
        return cls(*(env[name] for name in names), env.get("EVAL_PVE_SNAPSHOT") or "eval-clean-8g")

    def call(self, method: str, path: str, **parameters: object) -> object:
        connection = _PinnedConnection(self._host, self._port, self._pin, timeout=30)
        headers = {"Authorization": f"PVEAPIToken={self._token}"}
        body = None
        if parameters:
            body = urllib.parse.urlencode(parameters)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            connection.request(method, "/api2/json" + path, body, headers)
            reply = connection.getresponse()
            text = reply.read().decode(errors="replace")
        except (OSError, http.client.HTTPException) as error:
            raise VmError(f"Proxmox: {method} {path}: {type(error).__name__}: {error}") from None
        finally:
            connection.close()
        if reply.status != 200:
            shown = text[:300].replace(self._token, "<token>")
            raise VmError(f"Proxmox: {method} {path}: HTTP {reply.status} {reply.reason} {shown}")
        return json.loads(text)["data"]

    def _task(self, method: str, path: str, timeout: float = 300, **parameters: object) -> None:
        """Start something that takes a while, and wait until it has succeeded."""
        task = urllib.parse.quote(str(self.call(method, path, **parameters)), safe="")
        waited = 0.0
        while True:
            state = self.call("GET", f"/nodes/{self._node}/tasks/{task}/status")
            assert isinstance(state, dict)
            if state["status"] == "stopped":
                if state.get("exitstatus") != "OK":
                    raise VmError(f"Proxmox: {method} {path}: the task ended with {state.get('exitstatus')!r}")
                return
            if waited > timeout:
                raise VmError(f"Proxmox: {method} {path}: the task did not end within {timeout:g} s")
            self._sleep(1)
            waited += 1

    def rollback(self) -> None:
        self._task("POST", f"{self._vm}/snapshot/{self.snapshot}/rollback", start=1)

    def reset(self) -> None:
        """Like the reset button: nothing on the VM gets a chance to finish."""
        self._task("POST", f"{self._vm}/status/reset")


# --- the VM -----------------------------------------------------------------------------------------------------------


class Vm:
    def __init__(self, target: str, pve: Pve | None = None, *, run: Runner = subprocess.run):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]*@[^\s@/-][^\s@/]*", target):
            raise VmError("EVAL_VM must look like user@host")
        self.target = target
        self.user = target.partition("@")[0]
        self.pve = pve
        self._run = run
        # Not $TMPDIR: on macOS its path is so long that the name of a socket in it would not fit.
        self._folder = Path(tempfile.mkdtemp(prefix="e2e-", dir="/tmp"))
        self._shared = f"ControlPath={self._folder}/ssh"

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Vm":
        if not env.get("EVAL_VM"):
            raise VmError("not set in the environment: EVAL_VM")
        return cls(env["EVAL_VM"], Pve.from_env(env) if env.get("EVAL_PVE_URL") else None)

    def close(self) -> None:
        self.disconnect()
        shutil.rmtree(self._folder, ignore_errors=True)

    # Commands

    def ssh_argv(self, command: str, *, fresh: bool = False, connect_timeout: int = 10) -> list[str]:
        if fresh:
            sharing = ["ControlMaster=no", "ControlPath=none"]
        else:
            sharing = ["ControlMaster=auto", self._shared, "ControlPersist=60"]
        settings = [
            "BatchMode=yes",
            f"ConnectTimeout={connect_timeout}",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=3",
            *sharing,
        ]
        return ["ssh", *(word for setting in settings for word in ("-o", setting)), self.target, command]

    def ssh(
        self,
        command: str,
        *,
        check: bool = True,
        timeout: float = 600,
        fresh: bool = False,
        input: bytes | None = None,
        connect_timeout: int = 10,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run a command as the login user. `fresh` logs in again instead of sharing one connection."""
        stdin = {"stdin": subprocess.DEVNULL} if input is None else {"input": input}
        argv = self.ssh_argv(command, fresh=fresh, connect_timeout=connect_timeout)
        try:
            result = self._run(argv, capture_output=True, timeout=timeout, **stdin)
        except subprocess.TimeoutExpired:
            raise VmError(f"no end within {timeout:g} s: {command[:300]}") from None
        if check and result.returncode != 0:
            raise CommandFailed(command, result)
        return result

    def root(self, script: str, **options) -> subprocess.CompletedProcess[bytes]:
        """The same for a shell script as root."""
        return self.ssh(as_root(script), **options)

    def popen(self, script: str, stdout) -> subprocess.Popen[bytes]:
        """Start a shell script as root without waiting for it."""
        argv = self.ssh_argv(as_root(script))
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.STDOUT)

    def disconnect(self) -> None:
        """End the shared connection. A dead one would block every later command until it times out."""
        argv = ["ssh", "-o", self._shared, "-O", "exit", self.target]
        self._run(argv, capture_output=True, timeout=20)

    # Files

    def put(self, local: Path, remote: str) -> None:
        self.write(local.read_bytes(), remote)

    def write(self, data: bytes, remote: str) -> None:
        """As root, readable by root only. A reader never sees half of it."""
        new, name = shlex.quote(remote + ".new"), shlex.quote(remote)
        self.root(f"umask 077; cat > {new} && mv {new} {name}", input=data)

    def put_tree(self, files: Iterable[tuple[Path, str]], remote: str) -> None:
        """Replace the directory `remote` with these files, each given with its path in there."""
        name = shlex.quote(remote)
        unpack = f"tar -xzf - --no-same-owner --warning=no-timestamp -C {name}.new"
        self.root(
            f"set -e; umask 022; rm -rf {name}.new; mkdir -p {name}.new; {unpack}; rm -rf {name}; mv {name}.new {name}",
            input=pack(files),
        )

    def fetch(self, folder: str, names: Iterable[str], into: Path, *, strict: bool = True) -> None:
        """Copy files and directories below `folder`. Those that do not exist are left out if `strict` is false."""
        into.mkdir(parents=True, exist_ok=True)
        script = f"cd {shlex.quote(folder)} || exit; set -- {shlex.join(names)}; "
        if not strict:
            script += 'for name; do shift; [ ! -e "$name" ] || set -- "$@" "$name"; done; [ $# -gt 0 ] || exit 0; '
        archive = self.root(script + "exec tar -c -I 'gzip -1' -f - -- \"$@\"").stdout
        unpack(archive, into, strict=strict)

    # Runs

    def runs(self) -> set[str]:
        found = self.root(f"ls {LOGS} 2>/dev/null", check=False).stdout.decode(errors="replace").split()
        return {name for name in found if RUN_ID.fullmatch(name)}

    def get_run(self, run: str, into: Path) -> Path:
        """Copy a run's logs to `into/run`, and what its harness left for us to `into/home`."""
        if not RUN_ID.fullmatch(run):
            raise VmError(f"not a run id: {run!r}")
        self.fetch(LOGS, [run], into)
        shutil.rmtree(into / "run", ignore_errors=True)
        (into / run).rename(into / "run")
        # Only by name: anything else in there was made by an agent and may not even be a valid file name here.
        home = f"{AGENT_DATA}/{run}/home"
        if self.root(f"test -d {home}", check=False).returncode == 0:
            self.fetch(home, ["trace.jsonl", "report"], into / "home", strict=False)
        return into / "run"

    # The machine

    def wait_ssh(self, timeout: float = 180) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                if self.ssh("true", check=False, timeout=15, fresh=True, connect_timeout=3).returncode == 0:
                    return
            except VmError:
                pass
            if time.monotonic() > deadline:
                raise VmError(f"no SSH connection to the VM within {timeout:g} s")
            time.sleep(0.5)

    def _proxmox(self) -> Pve:
        return self.pve or Pve.from_env()  # which says what is missing

    def rollback(self) -> None:
        pve = self._proxmox()
        self.disconnect()
        pve.rollback()

    def reset(self) -> None:
        pve, before = self._proxmox(), self.boot_id()
        self.disconnect()
        pve.reset()
        self._wait_boot(before)

    def reboot(self) -> None:
        before = self.boot_id()
        self.root("systemctl reboot", check=False)
        self.disconnect()
        self._wait_boot(before)

    def boot_id(self) -> str:
        return self.ssh("cat /proc/sys/kernel/random/boot_id").stdout.decode().strip()

    def _wait_boot(self, before: str, timeout: float = 300) -> None:
        """Wait until the VM has started again and has settled."""
        deadline = time.monotonic() + timeout
        while True:
            self.wait_ssh(max(1, deadline - time.monotonic()))
            try:
                if self.ssh("cat /proc/sys/kernel/random/boot_id", fresh=True).stdout.decode().strip() != before:
                    break
            except VmError:
                pass  # it was going down
            if time.monotonic() > deadline:
                raise VmError(f"the VM did not start again within {timeout:g} s")
            time.sleep(0.5)
        self.ssh("systemctl is-system-running --wait", check=False, timeout=300)

    def clock_offset(self) -> float:
        """Seconds by which the VM's clock is ahead of ours."""
        before = time.time()
        there = float(self.ssh("date +%s.%N").stdout)
        return there - (before + time.time()) / 2


def as_root(script: str) -> str:
    return f"sudo -n sh -c {shlex.quote(script)}"


# --- archives ---------------------------------------------------------------------------------------------------------


def pack(files: Iterable[tuple[Path, str]]) -> bytes:
    """A compressed archive without anything of this machine in it: no owners, no attributes of macOS."""

    def neutral(member: tarfile.TarInfo) -> tarfile.TarInfo:
        member.uid = member.gid = 0
        member.uname = member.gname = "root"
        member.mode = 0o755 if member.mode & 0o111 else 0o644
        return member

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as archive:
        for path, name in files:
            archive.add(path, name, recursive=False, filter=neutral)
    return buffer.getvalue()


def unpack(data: bytes, into: Path, *, strict: bool) -> None:
    """Files and directories only. Anything else is an error, or left out if `strict` is false."""

    def plain(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
        if not (member.isfile() or member.isdir()):
            if strict:
                raise VmError(f"neither a file nor a directory: {member.name}")
            return None
        return tarfile.data_filter(member, path)

    if not data and not strict:
        return
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(into, filter=plain)
    except (tarfile.TarError, EOFError, OSError) as error:
        raise VmError(f"the archive from the VM cannot be unpacked: {type(error).__name__}: {error}") from error


# --- recording a run --------------------------------------------------------------------------------------------------


class Recording:
    """Everything observed from outside while one run takes place. Enter it, start the run, leave it, then `collect`.

    Each run gets stub servers and canaries of its own, so nothing has to be sorted out afterwards by time.
    """

    def __init__(self, vm: Vm, name: str):
        self.vm = vm
        self.name = name
        self._before: set[str] = set()
        self._heartbeat: subprocess.Popen[bytes] | None = None
        self.run: str | None = None

    def __enter__(self) -> "Recording":
        self._before = self.vm.runs()
        self.vm.root(f"{STUBNET} record {self.name}")
        # The canary on the VM's real interface must see packets that we know of. A quiet run would have none.
        self._heartbeat = self.vm.popen(f"while echo; do sleep {HEARTBEAT}; done", subprocess.DEVNULL)
        return self

    def __exit__(self, kind, *_) -> None:
        assert self._heartbeat is not None
        try:
            self.vm.root(f"{STUBNET} stop {self.name}")
        except VmError:
            if kind is None:  # otherwise the first error is the one to report
                raise
        finally:
            self._heartbeat.terminate()
            self._heartbeat.wait()

    def find_run(self) -> str | None:
        """The run that has started since. None if there is none yet."""
        new = self.vm.runs() - self._before
        if len(new) > 1:
            raise VmError(f"more than one run has started: {', '.join(sorted(new))}")
        self.run = next(iter(new), None)
        return self.run

    def collect(self, into: Path, **meta: object) -> None:
        """Copy everything to `into`, in the layout that `assertions.Run` reads."""
        if self.run is None and self.find_run() is None:
            raise VmError(f"{self.name}: no run was started")
        assert self.run is not None
        self.vm.get_run(self.run, into)
        self.vm.fetch(f"{WORK}/records", [self.name], into)
        shutil.rmtree(into / "stub", ignore_errors=True)
        (into / self.name).rename(into / "stub")
        (into / "meta.json").write_text(json.dumps({"name": self.name, "run": self.run, **meta}, indent=2) + "\n")
        self.vm.root(f"rm -rf {WORK}/records/{self.name}")
