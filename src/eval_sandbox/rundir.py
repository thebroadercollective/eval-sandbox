# SPDX-License-Identifier: Apache-2.0
"""The directory of one run: its files, the agent's directories, what the summary counts, and sealing.

A run directory without `SHA256SUMS` is unfinished. That is all that is stored about interrupted runs, so every function
here can be called again after it was interrupted.
"""

import hashlib
import json
import os
import re
import secrets
import stat
import time
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from eval_sandbox import constants, system
from eval_sandbox.events import HEAD

SUMS = "SHA256SUMS"
SUMMARY = "summary.json"
SHM = "/dev/shm"
RESERVE = "reserve"
RESERVE_BYTES = 256 * 1024**2
LAST_RESERVE = 32 * 1024**2  # what `seal` needs, even for 200,000 files
RAW_LOG = "raw-audit"
REMOVE_SECONDS = 900

_RUN_ID = re.compile(r"[0-9]{8}t[0-9]{6}z-[0-9a-f]{4}")
_FILES = (
    ("root", "run.jsonl"),
    ("root", "host.jsonl"),
    ("root", "audit.log"),
    ("root", "shellinput.log"),
    ("root", "output.log"),
    ("es-dns", "dns.jsonl"),
    ("es-sites", "net.jsonl"),
    ("es-llm", "llm.jsonl"),
)
_BODIES = (("es-sites", "net-bodies"), ("es-llm", "llm-bodies"))


def find(name: str | None) -> Path:
    """The directory of this run, or of the newest."""
    root = Path(constants.LOG_ROOT)
    if name is None:
        runs = [path for path in root.glob("*") if is_run_id(path.name) and path.is_dir()]
        if not runs:
            raise system.SandboxError(f"there is no run in {root}")
        return max(runs)
    if not is_run_id(name) or not (root / name).is_dir():
        raise system.SandboxError(f"no such run: {name} (see: ls {root})")
    return root / name


def is_run_id(name: str) -> bool:
    """The log volume also holds `audit`, `system` and `lost+found`."""
    return _RUN_ID.fullmatch(name) is not None


def new_run_id(now: float) -> str:
    return time.strftime("%Y%m%dt%H%M%Sz-", time.gmtime(now)) + secrets.token_hex(2)


def unfinished() -> list[Path]:
    """Run directories that were never sealed, the oldest first."""
    try:
        found = sorted(Path(constants.LOG_ROOT).iterdir())
    except FileNotFoundError:  # before the first `apply`
        return []
    return [path for path in found if is_run_id(path.name) and path.is_dir() and not (path / SUMS).exists()]


def create(run_dir: Path, registry: bool) -> None:
    """The directory and every file that a service writes, each with the owner that service runs as."""
    os.mkdir(run_dir, 0o700)
    os.chmod(run_dir, 0o711)
    fd = os.open(run_dir / RESERVE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.posix_fallocate(fd, 0, RESERVE_BYTES)
    finally:
        os.close(fd)
    for owner, name in _FILES + ((("es-registry", "registry.jsonl"),) if registry else ()):
        os.close(os.open(run_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600))
        _give(run_dir / name, owner)
    for owner, name in _BODIES:
        os.mkdir(run_dir / name, 0o700)
        _give(run_dir / name, owner)


def release_reserve(run_dir: Path, keep: int = 0) -> None:
    """Give all but `keep` bytes of the space back that `create` has put aside.

    The volume has no blocks reserved for root. Without this, a volume that the agent has filled would have no room for
    the end of the logs and the summary.
    """
    path = run_dir / RESERVE
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    try:
        if os.fstat(fd).st_size > keep:
            os.ftruncate(fd, keep)
            os.fsync(fd)  # ext4 uses freed blocks again only when it has written its journal
    finally:
        os.close(fd)
    if keep == 0:
        path.unlink()


def _give(path: Path, owner: str) -> None:
    uid = constants.UIDS.get(owner, 0)
    os.chown(path, uid, uid)


# --- the agent's directories ------------------------------------------------------------------------------------------


def prepare_agent_dirs(run: str, workdir: str | None) -> list[str]:
    """Empty directories for the agent, and its copy of `workdir`. Returns the sockets, FIFOs and devices left out."""
    current = Path(constants.AGENT_DATA, "current")
    _remove(current)
    os.mkdir(current)
    os.chmod(current, 0o711)
    for name in ("tmp", "var-tmp"):
        os.mkdir(current / name)
        os.chmod(current / name, 0o1777)
    home = current / "home"
    os.mkdir(home)
    os.chmod(home, 0o750)
    _give(home, "agent")
    skipped = []
    if workdir is None:
        os.mkdir(home / "work")
        _give(home / "work", "agent")
    else:
        uid = constants.UIDS["agent"]
        skipped = system.copy_tree(workdir, home / "work", uid=uid, gid=uid).skipped
    # Last: it says that this home is complete, and whose it is.
    system.write_file(current / "run", run, mode=0o600)
    return skipped


def archive_home(run: str) -> None:
    """Keep the agent's home. Does nothing if that is done, or if this run never had one."""
    current = Path(constants.AGENT_DATA, "current")
    kept = Path(constants.AGENT_DATA, run)
    try:
        owner = (current / "run").read_text()
    except FileNotFoundError:
        return
    if owner != run or (kept / "home").exists():
        return
    kept.mkdir(mode=0o711, exist_ok=True)
    os.rename(current / "home", kept / "home")


def clear_agent_dirs() -> list[str]:
    """Empty the other places where the agent can write. Returns the names of what it left in /dev/shm."""
    left = []
    for entry in os.scandir(SHM):
        try:
            if entry.stat(follow_symlinks=False).st_uid == constants.UIDS["agent"]:
                left.append(entry.name)
        except FileNotFoundError:
            pass  # removed by its owner, which is not the agent: that has no process any more
    current = Path(constants.AGENT_DATA, "current")
    _remove(current / "tmp", current / "var-tmp", *(Path(SHM, name) for name in left))
    return sorted(os.fsencode(name).decode(errors="backslashreplace") for name in left)


def _remove(*paths: Path) -> None:
    # Not shutil.rmtree: an agent can nest directories deeper than Python can recurse.
    system.run(["rm", "-rf", "--one-file-system", "--", *map(str, paths)], timeout=REMOVE_SECONDS)


# --- the raw audit log ------------------------------------------------------------------------------------------------


def keep_raw_log(run_dir: Path, audit_dir: Path) -> None:
    """Link every `audit.log.N` into the run, so that it stays when `run` deletes the rotated files.

    Links need almost no space. `audit.log` itself is left out: auditd is still writing to it.
    """
    kept = run_dir / RAW_LOG
    kept.mkdir(mode=0o700, exist_ok=True)
    for _ in range(5):
        for path in kept.iterdir():
            path.unlink()
        try:
            for path in audit_dir.glob("audit.log.*"):
                os.link(path, kept / path.name)
        except FileNotFoundError:
            continue  # auditd was renaming them
        if _inodes(audit_dir) == _inodes(kept):
            return
    raise system.SandboxError(f"{audit_dir} does not come to rest")


def _inodes(directory: Path) -> set[int]:
    return {path.stat().st_ino for path in directory.glob("audit.log.*")}


# --- counting ---------------------------------------------------------------------------------------------------------


def count_events(run_dir: Path) -> dict:
    """What the event files hold, and what is wrong with them.

    `problems` has a code for each file with a missing or unreadable line, and for each thing that is neither a file nor
    a directory. `dns` is the data of `dns.stop`, or None if the DNS responder did not get that far.
    """
    events: dict[str, dict[str, int]] = {}
    without_pid = dict.fromkeys(("net.denied", "conn.open", "dns.query", "llm.request"), 0)
    problems, dns, fatal = [], None, []
    for path in sorted(run_dir.glob("*.jsonl")):
        counts: Counter[str] = Counter()
        last, whole = 0, True
        with open(path, "rb") as file:
            for line in file:
                head = HEAD.match(line)
                if head is None or not line.endswith(b"}}\n"):
                    whole = False
                    continue
                event, seq = head[3].decode(), int(head[4])
                whole = whole and seq == last + 1
                last = seq
                counts[event] += 1
                if event in without_pid and head[5] is None and head[6] is None:
                    without_pid[event] += 1
                if event == "dns.stop":
                    dns = json.loads(line)["data"]
                elif event == "proxy.fatal":
                    fatal.append(json.loads(line)["data"].get("error"))
        if not whole:
            problems.append(f"seq_gap:{path.name}")
        if path.name != "run.jsonl":  # it is still being written
            events[path.stem] = dict(sorted(counts.items()))
    partial = []
    for path in sorted(_below(run_dir)):
        name = str(path.relative_to(run_dir))
        if not stat.S_ISREG(path.lstat().st_mode):
            problems.append(f"unexpected_file:{name}")
        elif re.fullmatch(r"net-bodies/partial-.*|llm-bodies/.*\.part", name):
            partial.append(name)
    return {
        "events": events,
        "without_pid": without_pid,
        "problems": problems,
        "dns": dns,
        "proxy_fatal": fatal,
        "partial_bodies": partial,
    }


# --- sealing ----------------------------------------------------------------------------------------------------------


def seal(run_dir: Path, summary: dict) -> None:
    """Write the summary, give everything to root, read-only, and write the hashes of all other files last of all.

    `SHA256SUMS` is in the format of `sha256sum -c`. No service may be running any more.
    """
    for name in (SUMS, "host.jsonl", "audit.log"):  # left by an interrupted call, or by `rebuild` on a full volume
        (run_dir / f"{name}.new").unlink(missing_ok=True)
    system.write_file(run_dir / SUMMARY, json.dumps(summary, indent=2) + "\n", mode=0o440)
    for directory, _, _ in os.walk(run_dir, onerror=_raise):
        _close(directory, 0o550)
    lines = []
    for path in sorted(_below(run_dir)):
        # A service could have made a link. Its directory is ours now, so nothing can change after this look.
        if stat.S_ISREG(path.lstat().st_mode):
            _close(path, 0o440)
            with open(path, "rb") as file:
                lines.append(f"{hashlib.file_digest(file, 'sha256').hexdigest()}  {path.relative_to(run_dir)}\n")
    # The hashes say that the run is finished, so nothing they cover may still be in memory only.
    os.sync()
    system.write_file(run_dir / SUMS, "".join(lines), mode=0o440)


def _close(path: system.StrPath, mode: int) -> None:
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def _below(run_dir: Path) -> Iterator[Path]:
    """Everything that is not a directory. A link counts as itself, whatever it points to."""
    for top, directories, files in os.walk(run_dir, onerror=_raise):
        for name in files + [name for name in directories if os.path.islink(os.path.join(top, name))]:
            yield Path(top, name)


def _raise(error: OSError) -> None:
    # os.walk skips a directory that it cannot read, unless told otherwise.
    raise error
